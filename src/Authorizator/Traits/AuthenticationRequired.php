<?php declare(strict_types=1);

namespace Flexsyscz\Security\Authorizator\Traits;

use Nette\Application\UI\Presenter;


/**
 * Authorization of a presenter: any logged-in user is allowed.
 *
 * @phpstan-require-extends Presenter
 */
trait AuthenticationRequired
{
	public function checkPermissions(mixed $element): bool
	{
		return $this->getUser()->isLoggedIn();
	}
}
