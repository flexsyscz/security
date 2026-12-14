<?php declare(strict_types=1);

namespace Tests\Resources;

use Flexsyscz\Security\Authorizator\Traits\AuthenticationRequired;


final class AuthPresenter extends TestPresenter
{
	use AuthenticationRequired;
}
