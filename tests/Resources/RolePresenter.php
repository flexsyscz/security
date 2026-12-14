<?php declare(strict_types=1);

namespace Tests\Resources;

use Flexsyscz\Security\Authorizator\Attributes\AllowedRole;
use Flexsyscz\Security\Authorizator\Traits\RoleRequired;


#[AllowedRole(Role::Admin, 'editor')]
final class RolePresenter extends TestPresenter
{
	use RoleRequired;

	public function actionDefault(): void
	{
	}


	#[AllowedRole('admin')]
	public function actionAdmin(): void
	{
	}


	#[AllowedRole(Role::Reader)]
	#[AllowedRole(Role::Editor)]
	public function actionRead(): void
	{
	}
}
