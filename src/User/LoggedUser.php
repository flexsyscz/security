<?php declare(strict_types=1);

namespace Flexsyscz\Security\User;

use Flexsyscz\Application\DI\Injectable;
use Flexsyscz\Model\Users\User;
use Flexsyscz\Model\Users\UsersFacade;
use Nette;


final class LoggedUser extends Nette\Security\User implements Injectable
{
	/** @var UsersFacade<covariant User> */
	private UsersFacade $usersFacade;


	/**
	 * @param  UsersFacade<covariant User>  $usersFacade
	 */
	public function injectUsersFacade(UsersFacade $usersFacade): void
	{
		$this->usersFacade = $usersFacade;
	}


	/**
	 * Returns the entity of the logged user, or null when the user is not logged in or does not exist.
	 */
	public function getEntity(): ?User
	{
		$id = $this->isLoggedIn() ? $this->getId() : null;
		if ($id === null) {
			return null;
		}

		$user = $this->usersFacade->getRepository()->getById($id);
		return $user instanceof User ? $user : null;
	}
}
